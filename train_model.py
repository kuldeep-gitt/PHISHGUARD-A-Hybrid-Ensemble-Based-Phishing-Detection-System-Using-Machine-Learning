import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, roc_auc_score
from sklearn.preprocessing import StandardScaler
import joblib
import os
import warnings
warnings.filterwarnings('ignore')

# Import our custom modules
from feature_extraction import URLFeatureExtractor
from real_data_collector import RealDataCollector

class RealPhishingModelTrainer:
    def __init__(self, use_advanced_features=True):
        """
        Initialize the Real Phishing Model Trainer
        
        Args:
            use_advanced_features: Whether to use advanced feature extraction
        """
        self.model = RandomForestClassifier(
            n_estimators=150,  # Increased from 100 for better performance
            max_depth=25,      # Increased from 20
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            class_weight='balanced',
            bootstrap=True,
            max_features='sqrt'
        )
        self.extractor = URLFeatureExtractor()
        self.scaler = StandardScaler()
        self.use_advanced_features = use_advanced_features
        self.feature_columns = None
        
    def load_or_create_dataset(self, force_refresh=False):
        """
        Load existing dataset or create new one
        
        Args:
            force_refresh: Force creation of new dataset even if one exists
        """
        if os.path.exists('data/real_phishing_dataset.csv') and not force_refresh:
            print("📁 Loading existing dataset...")
            df = pd.read_csv('data/real_phishing_dataset.csv')
        else:
            print("🔄 Creating new dataset...")
            collector = RealDataCollector()
            df = collector.create_final_dataset()
        
        # Basic data validation
        if df is None or len(df) == 0:
            raise ValueError("Dataset is empty or could not be loaded")
            
        print(f"✅ Dataset loaded: {len(df)} URLs")
        print(f"   - Phishing URLs: {df['label'].sum()}")
        print(f"   - Legitimate URLs: {len(df) - df['label'].sum()}")
        print(f"   - Phishing ratio: {df['label'].mean():.2%}")
        
        return df
    
    def extract_features(self, df, batch_size=100):
        """
        Extract features from URLs with comprehensive error handling and progress tracking
        
        Args:
            df: DataFrame containing URLs and labels
            batch_size: Number of URLs to process before progress update
        """
        features_list = []
        failed_urls = []
        successful_count = 0
        
        print("🔧 Extracting features from URLs...")
        
        for idx, row in df.iterrows():
            try:
                # Extract all features
                features = self.extractor.extract_all_features(row['url'])
                features['label'] = row['label']
                features_list.append(features)
                successful_count += 1
                
                # Progress tracking
                if (idx + 1) % batch_size == 0:
                    print(f"   Processed {idx + 1}/{len(df)} URLs "
                          f"({successful_count} successful, {len(failed_urls)} failed)")
                    
            except Exception as e:
                failed_urls.append({
                    'url': row['url'],
                    'error': str(e),
                    'label': row['label']
                })
                continue
        
        # Report results
        print(f"\n📊 Feature Extraction Summary:")
        print(f"   ✅ Successful: {successful_count}")
        print(f"   ❌ Failed: {len(failed_urls)}")
        
        if failed_urls:
            # Save failed URLs for analysis
            failed_df = pd.DataFrame(failed_urls)
            failed_df.to_csv('data/failed_urls_analysis.csv', index=False)
            print(f"   📄 Failed URLs saved to: data/failed_urls_analysis.csv")
            
            # Analyze failure patterns
            phishing_failures = len([f for f in failed_urls if f['label'] == 1])
            legit_failures = len([f for f in failed_urls if f['label'] == 0])
            print(f"   🔍 Failure analysis - Phishing: {phishing_failures}, "
                  f"Legitimate: {legit_failures}")
        
        if len(features_list) == 0:
            raise ValueError("No features could be extracted from any URLs")
            
        return pd.DataFrame(features_list)
    
    def preprocess_features(self, features_df):
        """
        Preprocess features for training
        
        Args:
            features_df: DataFrame with extracted features
        """
        print("🔧 Preprocessing features...")
        
        # Separate features and target
        self.feature_columns = [col for col in features_df.columns if col != 'label']
        X = features_df[self.feature_columns]
        y = features_df['label']
        
        # Handle missing values
        numeric_columns = X.select_dtypes(include=[np.number]).columns
        categorical_columns = X.select_dtypes(include=['object', 'bool']).columns
        
        # Fill numeric missing values with median
        for col in numeric_columns:
            if X[col].isnull().any():
                X[col] = X[col].fillna(X[col].median())
        
        # Fill categorical missing values with mode
        for col in categorical_columns:
            if X[col].isnull().any():
                X[col] = X[col].fillna(X[col].mode()[0] if len(X[col].mode()) > 0 else 'missing')
        
        # Convert categorical variables to numeric
        X_processed = X.copy()
        for col in categorical_columns:
            if col in X_processed.columns:
                X_processed[col] = pd.factorize(X_processed[col])[0]
        
        print(f"   Features after preprocessing: {X_processed.shape}")
        return X_processed, y
    
    def evaluate_model(self, model, X_test, y_test, y_pred, y_pred_proba=None):
        """
        Comprehensive model evaluation
        
        Args:
            model: Trained model
            X_test: Test features
            y_test: True labels
            y_pred: Predicted labels
            y_pred_proba: Predicted probabilities
        """
        print("\n" + "="*60)
        print("📊 COMPREHENSIVE MODEL EVALUATION")
        print("="*60)
        
        # Basic metrics
        accuracy = accuracy_score(y_test, y_pred)
        print(f"✅ Accuracy: {accuracy:.4f}")
        
        # Cross-validation scores
        cv_scores = cross_val_score(model, X_test, y_test, cv=5, scoring='accuracy')
        print(f"📈 Cross-validation Accuracy: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
        
        # ROC-AUC if probabilities are available
        if y_pred_proba is not None:
            roc_auc = roc_auc_score(y_test, y_pred_proba)
            print(f"📊 ROC-AUC Score: {roc_auc:.4f}")
        
        # Detailed classification report
        print(f"\n📋 Detailed Classification Report:")
        print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
        
        # Confusion matrix
        print(f"🎯 Confusion Matrix:")
        cm = confusion_matrix(y_test, y_pred)
        cm_df = pd.DataFrame(cm, 
                           index=['Actual Legit', 'Actual Phishing'],
                           columns=['Pred Legit', 'Pred Phishing'])
        print(cm_df)
        
        # Additional metrics
        tn, fp, fn, tp = cm.ravel()
        print(f"\n🔍 Additional Metrics:")
        print(f"   True Positive Rate (Sensitivity): {tp/(tp+fn):.4f}")
        print(f"   True Negative Rate (Specificity): {tn/(tn+fp):.4f}")
        print(f"   False Positive Rate: {fp/(fp+tn):.4f}")
        print(f"   False Negative Rate: {fn/(fn+tp):.4f}")
        
        return {
            'accuracy': accuracy,
            'cv_scores': cv_scores,
            'roc_auc': roc_auc if y_pred_proba is not None else None,
            'confusion_matrix': cm
        }
    
    def train_model(self, force_refresh=False):
        """
        Train the model with real data
        
        Args:
            force_refresh: Force recreation of dataset
        """
        print("🚀 Starting Real Phishing Model Training...")
        print("="*60)
        
        try:
            # Step 1: Load or create dataset
            df = self.load_or_create_dataset(force_refresh=force_refresh)
            
            # Step 2: Extract features
            features_df = self.extract_features(df)
            
            # Step 3: Preprocess features
            X, y = self.preprocess_features(features_df)
            
            # Step 4: Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            print(f"\n📊 Dataset Split:")
            print(f"   Training set: {X_train.shape[0]} samples")
            print(f"   Test set: {X_test.shape[0]} samples")
            print(f"   Features: {X_train.shape[1]}")
            
            # Step 5: Train model
            print("\n🎯 Training Random Forest model...")
            self.model.fit(X_train, y_train)
            
            # Step 6: Make predictions
            y_pred = self.model.predict(X_test)
            y_pred_proba = self.model.predict_proba(X_test)[:, 1]
            
            # Step 7: Evaluate model
            evaluation_results = self.evaluate_model(
                self.model, X_test, y_test, y_pred, y_pred_proba
            )
            
            # Step 8: Feature importance analysis
            feature_importance = self.analyze_feature_importance(X.columns)
            
            # Step 9: Save model and artifacts
            self.save_model_artifacts(features_df, X.columns)
            
            print("\n" + "="*60)
            print("🎉 TRAINING COMPLETED SUCCESSFULLY!")
            print("="*60)
            
            return evaluation_results['accuracy'], feature_importance
            
        except Exception as e:
            print(f"\n❌ Training failed with error: {e}")
            print("🔄 Falling back to synthetic data...")
            return self.train_with_synthetic_data()
    
    def analyze_feature_importance(self, feature_names):
        """Analyze and display feature importance"""
        print(f"\n🔍 FEATURE IMPORTANCE ANALYSIS")
        print("-" * 40)
        
        importance_scores = self.model.feature_importances_
        feature_importance = pd.DataFrame({
            'feature': feature_names,
            'importance': importance_scores
        }).sort_values('importance', ascending=False)
        
        print("📊 Top 15 Most Important Features:")
        for _, row in feature_importance.head(15).iterrows():
            print(f"   {row['feature']}: {row['importance']:.4f}")
        
        # Save feature importance
        feature_importance.to_csv('data/feature_importance.csv', index=False)
        print(f"   💾 Saved to: data/feature_importance.csv")
        
        return feature_importance
    
    def save_model_artifacts(self, features_df, feature_names):
        """Save model and all related artifacts"""
        print(f"\n💾 Saving model artifacts...")
        
        # Ensure directories exist
        os.makedirs('models', exist_ok=True)
        os.makedirs('data', exist_ok=True)
        
        # Save model
        joblib.dump(self.model, 'models/real_phishing_model.pkl')
        print(f"   ✅ Model saved: models/real_phishing_model.pkl")
        
        # Save feature names
        joblib.dump(list(feature_names), 'models/real_feature_names.pkl')
        print(f"   ✅ Feature names saved: models/real_feature_names.pkl")
        
        # Save processed features dataset
        features_df.to_csv('data/processed_features_dataset.csv', index=False)
        print(f"   ✅ Processed features saved: data/processed_features_dataset.csv")
        
        # Save training configuration
        config = {
            'model_type': 'RandomForest',
            'n_estimators': 150,
            'max_depth': 25,
            'feature_count': len(feature_names),
            'timestamp': pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')
        }
        joblib.dump(config, 'models/training_config.pkl')
        print(f"   ✅ Training config saved: models/training_config.pkl")
    
    def train_with_synthetic_data(self):
        """Fallback to synthetic data if real data fails"""
        print("🔄 Using synthetic data as fallback...")
        try:
            from train_model import PhishingModelTrainer
            trainer = PhishingModelTrainer()
            accuracy = trainer.train()
            return accuracy, None
        except ImportError:
            print("❌ Synthetic data trainer not available")
            return 0.0, None
    
    def load_trained_model(self):
        """Load a previously trained model"""
        try:
            self.model = joblib.load('models/real_phishing_model.pkl')
            self.feature_columns = joblib.load('models/real_feature_names.pkl')
            print("✅ Trained model loaded successfully")
            return True
        except FileNotFoundError:
            print("❌ No trained model found. Please train the model first.")
            return False

def main():
    """Main execution function"""
    print("🚀 REAL PHISHING DETECTION MODEL TRAINER")
    print("=" * 50)
    
    # Initialize trainer
    trainer = RealPhishingModelTrainer(use_advanced_features=True)
    
    # Train model
    accuracy, feature_importance = trainer.train_model(force_refresh=False)
    
    # Final summary
    if accuracy > 0:
        print(f"\n🎊 FINAL SUMMARY")
        print(f"   Model Accuracy: {accuracy:.4f}")
        print(f"   Top Feature: {feature_importance.iloc[0]['feature']} "
              f"({feature_importance.iloc[0]['importance']:.4f})")
        print(f"   Model saved in 'models/' directory")
        print(f"   Data artifacts saved in 'data/' directory")
    else:
        print("\n❌ Training failed. Please check the error messages above.")

if __name__ == "__main__":
    main()